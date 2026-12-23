mock_provider "azurerm" {}

variables {
  resource_group_name = "limen"
  location            = "westeurope"
  identities          = { limen_read = "limen-read", limen_write = "limen-write" }
  aks = {
    oidc_issuer_url  = "https://westeurope.oic.prod-aks.azure.com/t/c/"
    service_accounts = ["limen:worker-prod-db"]
  }
}

run "workers_may_act_as_each_identity" {
  command = plan

  assert {
    condition     = azurerm_federated_identity_credential.workers["limen_read/limen:worker-prod-db"].subject == "system:serviceaccount:limen:worker-prod-db" && length(azurerm_federated_identity_credential.workers) == 2
    error_message = "one credential per identity and worker service account"
  }
}
