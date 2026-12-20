# `validate` cannot compare two variables on Terraform 1.6, so the plan checks here.
resource "terraform_data" "preflight" {
  lifecycle {
    precondition {
      condition     = var.internal_ca != null || alltrue([for g in var.groups : g.component == "control-plane"])
      error_message = "internal_ca is required when any group is a proxy or worker: they need the control plane's CA certificate to trust it."
    }
  }
}

data "google_compute_zones" "available" {
  project = var.project_id
  region  = var.region
}

# ------------------------------------------------------------------- identity
resource "google_service_account" "this" {
  for_each = local.own_account

  project      = var.project_id
  account_id   = "${var.name}-${each.key}"
  display_name = "Limen ${each.value.component}"
}

resource "google_secret_manager_secret_iam_member" "read" {
  for_each = local.reads

  secret_id = each.value.secret
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${local.accounts[each.value.group]}"
}

# The publisher compares what is stored with what it has, so it reads too.
resource "google_secret_manager_secret_iam_member" "publish" {
  for_each = merge([
    for key, g in local.groups : {
      for role in ["secretVersionAdder", "secretAccessor"] : "${key}/${role}" => { group = key, role = role }
    } if g.publishes
  ]...)

  secret_id = var.internal_ca.secret_id
  role      = "roles/secretmanager.${each.value.role}"
  member    = "serviceAccount:${local.accounts[each.value.group]}"
}

resource "google_project_iam_member" "logs" {
  for_each = local.groups

  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${local.accounts[each.key]}"
}

# ------------------------------------------------------------------- firewall
# The admin port (/readyz, /metrics) has no authentication: only the sources
# named in admin_ingress_cidrs reach it.
resource "google_compute_firewall" "this" {
  for_each = merge([
    for key, g in local.groups : merge(
      g.port.main != null && length(g.ingress_cidrs) > 0 ? { "${key}-main" = { group = key, port = g.port.main, cidrs = g.ingress_cidrs } } : {},
      length(g.admin_ingress_cidrs) > 0 ? { "${key}-admin" = { group = key, port = g.port.admin, cidrs = g.admin_ingress_cidrs } } : {},
    )
  ]...)

  project       = var.project_id
  name          = "${var.name}-${each.key}"
  network       = local.groups[each.value.group].network
  direction     = "INGRESS"
  source_ranges = each.value.cidrs
  target_tags   = ["${var.name}-${each.value.group}"]

  allow {
    protocol = "tcp"
    ports    = [tostring(each.value.port)]
  }
}

# ------------------------------------------------------------------ instances
resource "google_compute_instance_template" "this" {
  for_each = local.groups

  project      = var.project_id
  region       = var.region
  name_prefix  = "${var.name}-${each.key}-"
  machine_type = each.value.machine_type
  tags         = ["${var.name}-${each.key}"]
  labels       = var.labels

  disk {
    source_image = var.boot_image
    boot         = true
    auto_delete  = true
    disk_size_gb = each.value.disk_size_gb
    disk_type    = "pd-balanced"
  }

  network_interface {
    subnetwork = each.value.subnetwork
    dynamic "access_config" {
      for_each = each.value.public_ip ? [1] : []
      content {}
    }
  }

  service_account {
    email  = local.accounts[each.key]
    scopes = ["cloud-platform"] # IAM is what limits it
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  # No SSH keys from project metadata, and a pinned host key for Limen's own discovery.
  metadata = {
    block-project-ssh-keys  = "TRUE"
    enable-guest-attributes = "TRUE"
  }
  metadata_startup_script = local.user_data[each.key]

  lifecycle { create_before_destroy = true }
}

resource "google_compute_region_instance_group_manager" "this" {
  for_each = local.groups

  project            = var.project_id
  region             = var.region
  name               = "${var.name}-${each.key}"
  base_instance_name = "${var.name}-${each.key}"
  target_size        = each.value.size

  version {
    instance_template = google_compute_instance_template.this[each.key].self_link_unique
  }

  dynamic "named_port" {
    for_each = each.value.port.main == null ? [] : [each.value.port.main]
    content {
      name = "limen"
      port = named_port.value
    }
  }

  # One new instance per zone at a time, and none taken away before it runs.
  update_policy {
    type                  = "PROACTIVE"
    minimal_action        = "REPLACE"
    max_surge_fixed       = length(data.google_compute_zones.available.names)
    max_unavailable_fixed = 0
  }

  depends_on = [
    google_secret_manager_secret_iam_member.read,
    google_secret_manager_secret_iam_member.publish,
  ]
}
