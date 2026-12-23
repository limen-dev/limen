data "azurerm_client_config" "current" {}

# Vault and storage account names are global.
resource "random_string" "suffix" {
  length  = 6
  upper   = false
  special = false
}

# --------------------------------------------------------- vault: keys, secrets
resource "azurerm_key_vault" "limen" {
  name                       = "${substr(var.name, 0, 16)}-${random_string.suffix.result}"
  location                   = var.location
  resource_group_name        = var.resource_group_name
  tenant_id                  = data.azurerm_client_config.current.tenant_id
  sku_name                   = var.ca_key_hsm ? "premium" : "standard"
  rbac_authorization_enabled = true
  purge_protection_enabled   = true
  soft_delete_retention_days = 90
  tags                       = var.tags
}

# Whoever applies this creates the keys and secrets. A new role can take a few
# minutes to work: if the first apply is refused, run it again.
resource "azurerm_role_assignment" "deployer" {
  for_each = toset(["Key Vault Crypto Officer", "Key Vault Secrets Officer"])

  scope                = azurerm_key_vault.limen.id
  role_definition_name = each.key
  principal_id         = data.azurerm_client_config.current.object_id
}

resource "azurerm_key_vault_key" "ca" {
  for_each = local.ca_keys

  name         = replace(each.key, "_", "-")
  key_vault_id = azurerm_key_vault.limen.id
  key_type     = var.ca_key_hsm ? "EC-HSM" : "EC"
  curve        = "P-256"
  key_opts     = ["sign", "verify"]
  tags         = var.tags

  # Everything that trusts this CA stops working if the key goes.
  lifecycle { prevent_destroy = true }
  depends_on = [azurerm_role_assignment.deployer]
}

# -------------------------------------------------------------------- database
resource "random_password" "database" {
  length      = 32
  special     = false # the password goes into a URL
  min_lower   = 1
  min_upper   = 1
  min_numeric = 1
}

# TLS is required by default (require_secure_transport).
resource "azurerm_postgresql_flexible_server" "limen" {
  name                          = "${var.name}-${random_string.suffix.result}"
  resource_group_name           = var.resource_group_name
  location                      = var.location
  version                       = var.database.version
  administrator_login           = "limen"
  administrator_password        = random_password.database.result
  sku_name                      = var.database.sku_name
  storage_mb                    = var.database.storage_mb
  zone                          = var.database.zone
  backup_retention_days         = var.database.backup_retention_days
  delegated_subnet_id           = var.database_subnet_id
  private_dns_zone_id           = var.database_private_dns_zone_id
  public_network_access_enabled = false
  tags                          = var.tags

  dynamic "high_availability" {
    for_each = var.database.highly_available ? [1] : []
    content { mode = "ZoneRedundant" }
  }

  lifecycle {
    prevent_destroy = true
    # A failover swaps these.
    ignore_changes = [zone, high_availability[0].standby_availability_zone]
  }
}

resource "azurerm_postgresql_flexible_server_database" "limen" {
  name      = "limen"
  server_id = azurerm_postgresql_flexible_server.limen.id

  lifecycle { prevent_destroy = true }
}

# --------------------------------------------------------------------- secrets
resource "random_password" "join_token" {
  for_each = local.join_tokens

  length  = 48 # static tokens must be at least 32 characters
  special = false
}

# The control plane publishes one more, internal-ca, when it has made it.
resource "azurerm_key_vault_secret" "this" {
  for_each = local.secret_names

  name         = each.key
  value        = local.secrets[each.key]
  key_vault_id = azurerm_key_vault.limen.id
  tags         = var.tags

  depends_on = [azurerm_role_assignment.deployer]
}

# --------------------------------------------------------------- audit storage
# Used for nothing else. No public access and no shared keys: Entra only.
resource "azurerm_storage_account" "audit" {
  name                            = coalesce(var.audit.storage_account_name, "${substr(replace(var.name, "-", ""), 0, 13)}audit${random_string.suffix.result}")
  resource_group_name             = var.resource_group_name
  location                        = var.location
  account_tier                    = "Standard"
  account_replication_type        = "ZRS"
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  shared_access_key_enabled       = false
  default_to_oauth_authentication = true
  tags                            = var.tags

  lifecycle { prevent_destroy = true }
}

resource "azurerm_storage_container" "audit" {
  name               = "audit"
  storage_account_id = azurerm_storage_account.audit.id
}

resource "azurerm_storage_container_immutability_policy" "audit" {
  storage_container_resource_manager_id = azurerm_storage_container.audit.id
  immutability_period_in_days           = var.audit.object_lock_days
  protected_append_writes_enabled       = false
  # A locked policy can never be shortened or removed.
  locked = var.audit.lock_retention
}

resource "azurerm_storage_management_policy" "audit" {
  count = var.audit.retention_days > 0 ? 1 : 0

  storage_account_id = azurerm_storage_account.audit.id
  rule {
    name    = "retention"
    enabled = true
    filters {
      prefix_match = ["${azurerm_storage_container.audit.name}/"]
      blob_types   = ["blockBlob"]
    }
    actions {
      base_blob { delete_after_days_since_creation_greater_than = var.audit.retention_days }
    }
  }
}

locals {
  audit_container = "${azurerm_storage_account.audit.name}/${azurerm_storage_container.audit.name}"
}

# -------------------------------------------------------- control plane access
resource "azurerm_user_assigned_identity" "control_plane" {
  name                = "${var.name}-control-plane"
  resource_group_name = var.resource_group_name
  location            = var.location
  tags                = var.tags
}

# Less than Key Vault Crypto User, which also encrypts, wraps and more.
resource "azurerm_role_definition" "sign" {
  name        = "${var.name}-ca-sign-${random_string.suffix.result}"
  scope       = azurerm_key_vault.limen.id
  description = "Read and sign with the Limen CA keys"

  permissions {
    actions      = []
    data_actions = ["Microsoft.KeyVault/vaults/keys/read", "Microsoft.KeyVault/vaults/keys/sign/action"]
  }
  assignable_scopes = [azurerm_key_vault.limen.id]
}

resource "azurerm_role_assignment" "sign" {
  for_each = azurerm_key_vault_key.ca

  scope              = each.value.resource_versionless_id
  role_definition_id = azurerm_role_definition.sign.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.control_plane.principal_id
  principal_type     = "ServicePrincipal"
}

# Read, list and write, with no delete. The immutability policy is what stops a
# write from replacing anything.
resource "azurerm_role_definition" "audit" {
  name        = "${var.name}-audit-writer-${random_string.suffix.result}"
  scope       = azurerm_storage_account.audit.id
  description = "Add to and read the Limen audit container"

  permissions {
    actions = ["Microsoft.Storage/storageAccounts/blobServices/containers/read"]
    data_actions = [
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
      "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/add/action",
    ]
  }
  assignable_scopes = [azurerm_storage_account.audit.id]
}

resource "azurerm_role_assignment" "audit" {
  scope              = azurerm_storage_container.audit.id
  role_definition_id = azurerm_role_definition.audit.role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.control_plane.principal_id
  principal_type     = "ServicePrincipal"
}

# AKS: the control plane's Kubernetes service accounts act as it.
resource "azurerm_federated_identity_credential" "control_plane" {
  for_each = var.aks == null ? toset([]) : var.aks.control_plane_groups

  name                      = "control-plane-${each.key}"
  user_assigned_identity_id = azurerm_user_assigned_identity.control_plane.id
  issuer                    = var.aks.oidc_issuer_url
  audience                  = ["api://AzureADTokenExchange"]
  subject                   = "system:serviceaccount:${var.aks.namespace}:control-plane-${each.key}"
}
