output "control_plane_environment" {
  description = "Plain LIMEN_* settings for every control plane (gcp-instances module: groups.<key>.environment)."
  value = merge(
    {
      LIMEN_CA_BACKEND          = "gcp-kms"
      LIMEN_KMS_INTERNAL_CA_KEY = local.ca_key_versions["internal_ca"]
      LIMEN_KMS_USER_CA_KEY     = local.ca_key_versions["user_ca"]
      LIMEN_KMS_SSH_USER_CA_KEY = local.ca_key_versions["ssh_user_ca"]
      LIMEN_KMS_SSH_HOST_CA_KEY = local.ca_key_versions["ssh_host_ca"]
      LIMEN_OIDC_ISSUER         = var.oidc.issuer
      LIMEN_OIDC_CLIENT_ID      = var.oidc.client_id
      LIMEN_AUDIT_GCS_BUCKET    = google_storage_bucket.audit.name
      LIMEN_ENVIRONMENT         = var.name
    },
    length(var.proxy_dns_names) > 0 ? { LIMEN_PROXY_DNS_NAMES = join(",", var.proxy_dns_names) } : {},
    var.console_public_url == null ? {} : { LIMEN_CONSOLE_PUBLIC_URL = var.console_public_url },
  )
}

output "control_plane_secrets" {
  description = "Secret Manager secrets for every control plane, as environment variable name => secret id."
  value = merge(
    { LIMEN_DATABASE_URL = google_secret_manager_secret.this["database-url"].id },
    length(local.join_tokens) > 0 ? { LIMEN_STATIC_JOIN_TOKENS = google_secret_manager_secret.this["static-join-tokens"].id } : {},
  )
}

output "control_plane_service_account" {
  description = "Email of the control plane's service account: it signs with the CA keys and adds to the audit bucket."
  value       = google_service_account.control_plane.email
}

output "internal_ca_secret_id" {
  description = "Secret the control plane publishes its internal CA certificate to; pass it as internal_ca = { secret_id = ... } to the gcp-instances module."
  value       = google_secret_manager_secret.internal_ca.id
}

output "join_token_secret_ids" {
  description = "Per group (\"proxy-<key>\", \"worker-<key>\"): the secret that holds its LIMEN_JOIN_TOKEN."
  value       = { for k, _ in local.join_tokens : k => google_secret_manager_secret.this["join-token-${k}"].id }
}

output "audit_bucket" {
  description = "Audit bucket name."
  value       = google_storage_bucket.audit.name
}

output "audit_dataset" {
  description = "BigQuery dataset with the events table. The Grafana data source's default dataset."
  value       = google_bigquery_dataset.audit.dataset_id
}

output "grafana_service_account" {
  description = "Email of the read-only service account for Grafana."
  value       = google_service_account.grafana.email
}

output "ca_key_versions" {
  description = "Resource name of each of the four key versions, by role."
  value       = local.ca_key_versions
}

output "helm_values" {
  description = "Values for deploy/helm/limen on GKE. Save with: terraform output -raw helm_values > limen-values.yaml"
  value = yamlencode({
    proxyDefaults  = { namePrefix = local.name_prefix }
    workerDefaults = { namePrefix = local.name_prefix }
    controlPlaneDefaults = {
      oidc           = { issuer = var.oidc.issuer, clientId = var.oidc.client_id }
      auditGcsBucket = google_storage_bucket.audit.name
      caBackend      = "gcp-kms"
      kms = {
        internalCaKey = local.ca_key_versions["internal_ca"]
        userCaKey     = local.ca_key_versions["user_ca"]
        sshUserCaKey  = local.ca_key_versions["ssh_user_ca"]
        sshHostCaKey  = local.ca_key_versions["ssh_host_ca"]
      }
      serviceAccount = {
        create      = true
        annotations = { "iam.gke.io/gcp-service-account" = google_service_account.control_plane.email }
      }
      extraEnv = concat(
        length(var.proxy_dns_names) > 0 ? [{ name = "LIMEN_PROXY_DNS_NAMES", value = join(",", var.proxy_dns_names) }] : [],
        var.console_public_url == null ? [] : [{ name = "LIMEN_CONSOLE_PUBLIC_URL", value = var.console_public_url }],
        length(local.join_tokens) > 0 ? [{ name = "LIMEN_STATIC_JOIN_TOKENS", valueFrom = { secretKeyRef = { name = "limen-static-join-tokens", key = "tokens" } } }] : [],
      )
    }
  })
}

output "kubernetes_secrets" {
  description = "Values for the Kubernetes Secrets the chart reads: database URL, the control plane's static tokens, and one token per proxy and worker group."
  sensitive   = true
  value = {
    database_url       = local.database_url
    static_join_tokens = local.static_join_tokens
    join_tokens        = { for k, p in random_password.join_token : k => p.result }
  }
}
