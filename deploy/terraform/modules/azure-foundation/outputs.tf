output "control_plane_environment" {
  description = "Plain LIMEN_* settings for every control plane (azure-instances module: groups.<key>.environment)."
  value = merge(
    {
      LIMEN_CA_BACKEND            = "azure-key-vault"
      LIMEN_KMS_INTERNAL_CA_KEY   = local.ca_key_versions["internal_ca"]
      LIMEN_KMS_USER_CA_KEY       = local.ca_key_versions["user_ca"]
      LIMEN_KMS_SSH_USER_CA_KEY   = local.ca_key_versions["ssh_user_ca"]
      LIMEN_KMS_SSH_HOST_CA_KEY   = local.ca_key_versions["ssh_host_ca"]
      LIMEN_OIDC_ISSUER           = var.oidc.issuer
      LIMEN_OIDC_CLIENT_ID        = var.oidc.client_id
      LIMEN_AUDIT_AZURE_CONTAINER = local.audit_container
      LIMEN_ENVIRONMENT           = var.name
    },
    length(var.proxy_dns_names) > 0 ? { LIMEN_PROXY_DNS_NAMES = join(",", var.proxy_dns_names) } : {},
    var.console_public_url == null ? {} : { LIMEN_CONSOLE_PUBLIC_URL = var.console_public_url },
  )
}

output "control_plane_secrets" {
  description = "Key Vault secrets for every control plane, as environment variable name => versionless secret URL."
  value = merge(
    { LIMEN_DATABASE_URL = azurerm_key_vault_secret.this["database-url"].versionless_id },
    length(local.join_tokens) > 0 ? { LIMEN_STATIC_JOIN_TOKENS = azurerm_key_vault_secret.this["static-join-tokens"].versionless_id } : {},
  )
}

output "control_plane_identity" {
  description = "The control plane's managed identity: it signs with the CA keys and adds to the audit container."
  value = {
    id           = azurerm_user_assigned_identity.control_plane.id
    client_id    = azurerm_user_assigned_identity.control_plane.client_id
    principal_id = azurerm_user_assigned_identity.control_plane.principal_id
  }
}

output "key_vault_id" {
  description = "The vault that holds the keys and secrets."
  value       = azurerm_key_vault.limen.id
}

output "internal_ca_secret_id" {
  description = "Secret the control plane publishes its internal CA certificate to; pass it as internal_ca = { secret_id = ... } to the azure-instances module."
  value       = "${azurerm_key_vault.limen.vault_uri}secrets/internal-ca"
}

output "join_token_secret_ids" {
  description = "Per group (\"proxy-<key>\", \"worker-<key>\"): the secret that holds its LIMEN_JOIN_TOKEN."
  value       = { for k, _ in local.join_tokens : k => azurerm_key_vault_secret.this["join-token-${k}"].versionless_id }
}

output "audit_container" {
  description = "Audit container, as <storage account>/<container>."
  value       = local.audit_container
}

output "audit_container_resource_id" {
  description = "Resource id of the audit container: give the Synapse reader Storage Blob Data Reader on it (deploy/grafana/README.md)."
  value       = azurerm_storage_container.audit.id
}

output "ca_key_versions" {
  description = "URL of each of the four key versions, by role."
  value       = local.ca_key_versions
}

output "helm_values" {
  description = "Values for deploy/helm/limen on AKS. Save with: terraform output -raw helm_values > limen-values.yaml"
  value = yamlencode({
    proxyDefaults  = { namePrefix = local.name_prefix }
    workerDefaults = { namePrefix = local.name_prefix }
    controlPlaneDefaults = {
      oidc                = { issuer = var.oidc.issuer, clientId = var.oidc.client_id }
      auditAzureContainer = local.audit_container
      caBackend           = "azure-key-vault"
      kms = {
        internalCaKey = local.ca_key_versions["internal_ca"]
        userCaKey     = local.ca_key_versions["user_ca"]
        sshUserCaKey  = local.ca_key_versions["ssh_user_ca"]
        sshHostCaKey  = local.ca_key_versions["ssh_host_ca"]
      }
      podLabels = { "azure.workload.identity/use" = "true" }
      serviceAccount = {
        create      = true
        annotations = { "azure.workload.identity/client-id" = azurerm_user_assigned_identity.control_plane.client_id }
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
