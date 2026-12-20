# Plans every component with a mocked provider: no project and no credentials.
mock_provider "google" {
  mock_data "google_compute_zones" {
    defaults = { names = ["europe-west1-b", "europe-west1-c", "europe-west1-d"] }
  }
}

variables {
  project_id  = "acme-prod"
  region      = "europe-west1"
  name        = "limen-test"
  internal_ca = { secret_id = "projects/acme-prod/secrets/limen-test-internal-ca" }
  groups = {
    cp = { component = "control-plane", image = "example.com/limen-control-plane:1", network = "projects/p/global/networks/n", subnetwork = "projects/p/regions/europe-west1/subnetworks/s", service_account = "limen-test-control-plane@acme-prod.iam.gserviceaccount.com", secrets = { LIMEN_DATABASE_URL = "projects/acme-prod/secrets/limen-test-database-url" }, ingress_cidrs = ["10.0.0.0/16"] }
    px = { component = "proxy", image = "example.com/limen-proxy:1", network = "projects/p/global/networks/n", subnetwork = "projects/p/regions/europe-west1/subnetworks/s", ingress_cidrs = ["0.0.0.0/0"] }
    wk = { component = "worker", image = "example.com/limen-worker:1", network = "projects/p/global/networks/n", subnetwork = "projects/p/regions/europe-west1/subnetworks/s", admin_ingress_cidrs = ["10.0.0.0/16"] }
  }
}

run "plans_every_component" {
  command = plan

  assert {
    condition     = output.groups["cp"].environment.LIMEN_SPOOL_MODE == "ephemeral" && output.groups["cp"].environment.LIMEN_DRAIN_TIMEOUT == "20s"
    error_message = "a control plane has no disk that survives it, and drains for 20 s"
  }
  assert {
    condition     = output.groups["wk"].environment.LIMEN_DRAIN_TIMEOUT_SECS == "50"
    error_message = "a worker drains 30 s inside its stop timeout"
  }
  assert {
    condition     = toset(keys(google_compute_firewall.this)) == toset(["cp-main", "px-main", "wk-admin"])
    error_message = "a port is open only to the sources named for it, and a worker has no service port"
  }
  assert {
    condition     = toset(keys(google_secret_manager_secret_iam_member.read)) == toset(["cp/LIMEN_DATABASE_URL", "px/internal-ca", "wk/internal-ca"])
    error_message = "each group reads its own secrets only"
  }
}

run "a_worker_needs_the_internal_ca" {
  command = plan
  variables {
    internal_ca = null
  }
  expect_failures = [terraform_data.preflight]
}

run "refuses_a_stop_timeout_the_cloud_cuts_short" {
  command = plan
  variables {
    groups = { wk = { component = "worker", image = "example.com/limen-worker:1", network = "projects/p/global/networks/n", subnetwork = "projects/p/regions/europe-west1/subnetworks/s", stop_timeout = 3600 } }
  }
  expect_failures = [var.groups]
}
