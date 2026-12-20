mock_provider "google" {}

variables {
  project_id              = "acme-prod"
  identities              = { limen_read = "limen-read", limen_write = "limen-write" }
  project_roles           = ["roles/cloudsql.instanceUser", "roles/cloudsql.client"]
  worker_service_accounts = ["limen-worker@acme-prod.iam.gserviceaccount.com"]
}

run "workers_may_act_as_each_identity" {
  command = plan

  assert {
    condition     = length(google_service_account_iam_member.workers) == 2 && length(google_project_iam_member.login) == 4
    error_message = "one grant per identity and worker, and each identity's own login roles"
  }
}

run "refuses_a_shared_identity" {
  command = plan
  variables {
    identities = { limen_read = "limen-both", limen_write = "limen-both" }
  }
  expect_failures = [var.identities]
}
