# One service account per user a Limen role names (ADR-0057). None has a key.
resource "google_service_account" "this" {
  for_each = var.identities

  project      = var.project_id
  account_id   = each.value
  display_name = "Limen user ${each.key}"
}

resource "google_project_iam_member" "login" {
  for_each = { for p in setproduct(keys(var.identities), var.project_roles) : "${p[0]}/${p[1]}" => { user = p[0], role = p[1] } }

  project = var.project_id
  role    = each.value.role
  member  = google_service_account.this[each.value.user].member
}

# On each account, never on the project: there it would cover every account.
resource "google_service_account_iam_member" "workers" {
  for_each = { for p in setproduct(keys(var.identities), var.worker_service_accounts) : "${p[0]}/${p[1]}" => { user = p[0], worker = p[1] } }

  service_account_id = google_service_account.this[each.value.user].name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = "serviceAccount:${each.value.worker}"
}
