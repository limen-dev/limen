# ------------------------------------------------------------- CA signing keys
resource "google_kms_key_ring" "ca" {
  project  = var.project_id
  name     = "${var.name}-ca"
  location = var.region
}

resource "google_kms_crypto_key" "ca" {
  for_each = local.ca_keys

  name     = replace(each.key, "_", "-")
  key_ring = google_kms_key_ring.ca.id
  purpose  = "ASYMMETRIC_SIGN"
  labels   = var.labels

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = var.ca_key_protection_level
  }

  # Everything that trusts this CA stops working if the key goes.
  lifecycle { prevent_destroy = true }
}

# -------------------------------------------------------------------- database
resource "random_password" "database" {
  length  = 32
  special = false # the password goes into a URL
}

resource "google_sql_database_instance" "limen" {
  project             = var.project_id
  name                = var.name
  region              = var.region
  database_version    = var.database.version
  deletion_protection = var.database.deletion_protection

  settings {
    tier                        = var.database.tier
    edition                     = "ENTERPRISE"
    availability_type           = var.database.highly_available ? "REGIONAL" : "ZONAL"
    disk_size                   = var.database.disk_size_gb
    disk_autoresize             = true
    deletion_protection_enabled = var.database.deletion_protection
    user_labels                 = var.labels

    ip_configuration {
      ipv4_enabled    = false
      private_network = var.network_id
      # Limen's client requires TLS (mTLS everywhere, design §5).
      ssl_mode = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      backup_retention_settings { retained_backups = var.database.backup_retention_days }
    }
  }
}

resource "google_sql_database" "limen" {
  project  = var.project_id
  name     = "limen"
  instance = google_sql_database_instance.limen.name
}

resource "google_sql_user" "limen" {
  project  = var.project_id
  name     = "limen"
  instance = google_sql_database_instance.limen.name
  password = random_password.database.result
}

# --------------------------------------------------------------------- secrets
resource "random_password" "join_token" {
  for_each = local.join_tokens

  length  = 48 # static tokens must be at least 32 characters
  special = false
}

resource "google_secret_manager_secret" "this" {
  for_each = local.secret_names

  project   = var.project_id
  secret_id = "${var.name}-${each.key}"
  labels    = var.labels
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_version" "this" {
  for_each = local.secret_names

  secret      = google_secret_manager_secret.this[each.key].id
  secret_data = local.secrets[each.key]
}

# The control plane creates the internal CA certificate, so nobody can write it
# in advance: it starts without a version. A public certificate, not a secret.
resource "google_secret_manager_secret" "internal_ca" {
  project   = var.project_id
  secret_id = "${var.name}-internal-ca"
  labels    = var.labels
  replication {
    auto {}
  }
}

# -------------------------------------------------------- control plane access
resource "google_service_account" "control_plane" {
  project      = var.project_id
  account_id   = "${var.name}-control-plane"
  display_name = "Limen control plane"
}

resource "google_kms_crypto_key_iam_member" "sign" {
  for_each = google_kms_crypto_key.ca

  crypto_key_id = each.value.id
  role          = "roles/cloudkms.signerVerifier"
  member        = google_service_account.control_plane.member
}

# Create and read. Nothing here can delete or replace an object.
resource "google_storage_bucket_iam_member" "audit" {
  for_each = toset(["roles/storage.objectCreator", "roles/storage.objectViewer"])

  bucket = google_storage_bucket.audit.name
  role   = each.key
  member = google_service_account.control_plane.member
}

# GKE: the control plane's Kubernetes service accounts act as it.
resource "google_service_account_iam_member" "workload_identity" {
  for_each = var.gke == null ? toset([]) : var.gke.control_plane_groups

  service_account_id = google_service_account.control_plane.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.gke.namespace}/control-plane-${each.key}]"
}
