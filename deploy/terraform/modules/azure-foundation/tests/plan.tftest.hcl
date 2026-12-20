# Plans the module with mocked providers: no subscription and no credentials.
mock_provider "azurerm" {
  mock_data "azurerm_client_config" {
    defaults = {
      tenant_id = "0a1b2c3d-0000-1111-2222-333344445555"
      object_id = "0a1b2c3d-0000-1111-2222-333344445556"
    }
  }
}

variables {
  resource_group_name          = "limen"
  location                     = "westeurope"
  name                         = "limen-test"
  database_subnet_id           = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/main/subnets/db"
  database_private_dns_zone_id = "/subscriptions/0a1b2c3d-0000-1111-2222-333344445555/resourceGroups/net/providers/Microsoft.Network/privateDnsZones/limen.postgres.database.azure.com"
  oidc                         = { issuer = "https://idp.example.com", client_id = "limen" }
  proxy_groups                 = ["public"]
  worker_groups                = ["prod-db"]
  aks                          = { oidc_issuer_url = "https://westeurope.oic.prod-aks.azure.com/t/c/" }
}

run "plans_with_safe_defaults" {
  command = plan

  assert {
    condition     = length(azurerm_key_vault_key.ca) == 4 && alltrue([for k in azurerm_key_vault_key.ca : k.curve == "P-256" && k.key_type == "EC-HSM"])
    error_message = "four P-256 keys in an HSM, one per CA"
  }
  assert {
    condition     = azurerm_key_vault.limen.purge_protection_enabled && azurerm_key_vault.limen.sku_name == "premium"
    error_message = "HSM keys need a Premium vault, and nobody may purge it"
  }
  assert {
    condition     = !anytrue([for a in azurerm_role_definition.audit.permissions[0].data_actions : endswith(a, "/delete")])
    error_message = "the control plane may never delete audit objects"
  }
  assert {
    condition     = !azurerm_storage_account.audit.shared_access_key_enabled && !azurerm_storage_account.audit.allow_nested_items_to_be_public && !azurerm_storage_container_immutability_policy.audit.locked
    error_message = "Entra only, never public, and locking is the caller's decision"
  }
  assert {
    condition     = azurerm_federated_identity_credential.control_plane["core"].subject == "system:serviceaccount:limen:control-plane-core"
    error_message = "the chart's service account for group core acts as the control plane's identity"
  }
  assert {
    condition     = length(azurerm_key_vault_secret.this) == 4
    error_message = "database URL, static tokens and one join token per group; nothing for the internal CA yet"
  }
}
